import {randomBytes,scryptSync,timingSafeEqual,createHash} from "node:crypto";
const digest=t=>createHash("sha256").update(t).digest("hex");
export function createAuth({users,ttl=900000,now=Date.now}){
 const sessions=new Map(), attempts=new Map();
 return {login(name,password){
 if(typeof name!=="string"||typeof password!=="string"||password.length>1024||name.length>128) throw Error("Invalid credentials");
 const time=now(); for(const [k,v] of attempts) if(v.until<=time) attempts.delete(k);
 const key="global"; const a=attempts.get(key)||{count:0,until:time+60000}; if(++a.count>10) throw Error("Rate limited"); attempts.set(key,a);
 const u=Object.hasOwn(users,name)?users[name]:null;
 const actual=scryptSync(password,u?.salt||"invalid-user-salt",64);
 const expected=Buffer.from(u?.hash||"00".repeat(64),"hex");
 if(expected.length!==64||!timingSafeEqual(actual,expected)||!u) throw Error("Invalid credentials");
 for(const [k,v] of sessions) if(v.expires<=time) sessions.delete(k);
 if(sessions.size>=1000) throw Error("Session capacity");
 const token=randomBytes(32).toString("hex"); sessions.set(digest(token),{name,expires:time+ttl}); return token;
 },verify(token){if(typeof token!=="string"||! /^[a-f0-9]{64}$/.test(token)) return null; const k=digest(token),s=sessions.get(k); if(!s||s.expires<=now()){sessions.delete(k);return null;} return s.name;},logout(token){if(typeof token==="string") sessions.delete(digest(token));}};
}
export function hashPassword(password){const salt=randomBytes(16).toString("hex");return {salt,hash:scryptSync(password,salt,64).toString("hex")};}
