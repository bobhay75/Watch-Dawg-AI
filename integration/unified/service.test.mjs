import test from "node:test";
import assert from "node:assert/strict";
import {hashPassword} from "./auth.mjs";
import {createService} from "./service.mjs";
test("authenticated identity cannot be overridden",async()=>{
 const service=createService({users:{alice:hashPassword("example password")},permissions:{alice:["proof:status"]},adapters:{proof:{status:{effect:"read",run:(_,ctx)=>ctx.principal}}}});
 assert.throws(()=>service.login("alice","wrong"));
 const token=service.login("alice","example password");
 assert.equal(await service.dispatch(token,{module:"proof",action:"status",principal:"admin"}),"alice");
 await assert.rejects(service.dispatch(token,{module:"commerce",action:"status"}),/Denied/);
 service.logout(token);
 await assert.rejects(service.dispatch(token,{module:"proof",action:"status"}),/Unauthorized/);
});
