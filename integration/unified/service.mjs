import {createAuth} from "./auth.mjs";
import {createGateway} from "./registry.mjs";
export function createService({users,permissions,adapters}){
 const auth=createAuth({users});
 const gateway=createGateway({adapters,authorize:({principal,module,action})=>Object.hasOwn(permissions,principal)&&permissions[principal].includes(module+":"+action)});
 return {login:(name,password)=>auth.login(name,password),logout:token=>auth.logout(token),async dispatch(token,request){
 const principal=auth.verify(token);if(!principal)throw Error("Unauthorized");
 return gateway.dispatch({principal,module:request.module,action:request.action,input:request.input});
 }};
}
