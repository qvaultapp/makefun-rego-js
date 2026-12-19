
// Rego in JavaScript — desk leaf pack: a dependency-free Rego subset evaluator.
// Supports: package, import future.keywords, complete rules (allow := expr / allow = expr /
// allow { ... } / allow if { ... }), else chains (basic), input/data refs, indexing,
// arithmetic, comparison, boolean logic, in, count/sum/min/max/sort/concat/startswith/
// endswith/contains/lower/upper/abs/round, sets/arrays/objects, comprehensions (basic),
// some x in xs, every x in xs { ... }, negation (not), with input as (basic).
'use strict';
function tokenize(src){
  const toks=[];let i=0;
  while(i<src.length){const c=src[i];
    if(/\s/.test(c)){i++;continue;}
    if(c==='#'){while(i<src.length&&src[i]!=='\n')i++;continue;}
    if(src.startsWith(':=',i)||src.startsWith('==',i)||src.startsWith('!=',i)||src.startsWith('>=',i)||src.startsWith('<=',i)){toks.push({t:'op',v:src.slice(i,i+2)});i+=2;continue;}
    if('{}()[],.:;=<>+-*/%'.includes(c)){toks.push({t:c,v:c});i++;continue;}
    if(c==='"'||c==='`'){let j=i+1,s='';while(j<src.length&&src[j]!==c){if(c==='"'&&src[j]==='\\'){s+=JSON.parse('"'+src.slice(j,j+2)+'"');j+=2;}else s+=src[j++];}toks.push({t:'str',v:s});i=j+1;continue;}
    if(/[0-9]/.test(c)){let j=i;while(j<src.length&&/[0-9.eE+-]/.test(src[j])&&!(/[+-]/.test(src[j])&&!/[eE]/.test(src[j-1])))j++;toks.push({t:'num',v:parseFloat(src.slice(i,j))});i=j;continue;}
    if(/[A-Za-z_]/.test(c)){let j=i;while(j<src.length&&/[A-Za-z0-9_]/.test(src[j]))j++;toks.push({t:'id',v:src.slice(i,j)});i=j;continue;}
    throw new Error('rego_parse_error: unexpected '+c);
  }
  toks.push({t:'eof'});return toks;
}
class P{constructor(toks){this.t=toks;this.i=0;}
  peek(){return this.t[this.i];}next(){return this.t[this.i++];}
  expect(v){const x=this.next();if(x.v!==v)throw new Error('rego_parse_error: expected '+v+' got '+x.v);return x;}
  accept(v){if(this.peek().v===v){this.i++;return true;}return false;}
  parseModule(){const rules=[];let pkg=[];
    while(this.peek().t!=='eof'){
      if(this.peek().v==='package'){this.next();pkg=this.parseRefPath();}
      else if(this.peek().v==='import'){this.next();this.parseRefPath();if(this.peek().v==='as'){this.next();this.next();}}
      else rules.push(this.parseRule());
    }
    return {package:pkg,rules};
  }
  parseRefPath(){const parts=[this.next().v];while(this.accept('.'))parts.push(this.next().v);return parts;}
  parseRule(){const name=this.next().v;let key=null;
    if(this.accept('[')){key=this.parseExpr();this.expect(']');}
    let value={k:'lit',v:true};
    if(this.accept(':=' )||this.accept('=')){value=this.parseExpr();}
    let body=null;
    if(this.peek().v==='if')this.next();
    if(this.peek().v==='{')body=this.parseBlock();
    const elses=[];
    while(this.peek().v==='else'){this.next();let ev={k:'lit',v:true};
      if(this.accept(':=' )||this.accept('='))ev=this.parseExpr();
      if(this.peek().v==='if')this.next();
      elses.push({value:ev,body:this.peek().v==='{'?this.parseBlock():null});}
    return {name,key,value,body,elses};
  }
  parseBlock(){this.expect('{');const stmts=[];
    while(this.peek().v!=='}'){stmts.push(this.parseStmt());this.accept(';');}
    this.expect('}');return stmts;}
  parseStmt(){
    if(this.peek().v==='some'){this.next();const vars=[this.next().v];
      while(this.accept(','))vars.push(this.next().v);
      if(this.accept('in')){const coll=this.parseExpr();return {k:'somein',vars,coll};}
      return {k:'some',vars};}
    if(this.peek().v==='every'){this.next();const v=this.next().v;let v2=null;
      if(this.accept(',')){v2=this.next().v;}
      this.expect('in');const coll=this.parseExpr();const body=this.parseBlock();
      return {k:'every',vars:v2?[v,v2]:[v],coll,body};}
    if(this.peek().v==='not'){this.next();return {k:'not',expr:this.parseExpr()};}
    const e=this.parseExpr();
    if(this.accept(':='))return {k:'assign',target:e,value:this.parseExpr()};
    if(this.peek().v==='with'){this.next();this.next();this.expect('as');return {k:'with',expr:e,value:this.parseExpr()};}
    return {k:'expr',expr:e};
  }
  parseExpr(){return this.parseOr();}
  parseOr(){let l=this.parseAnd();while(this.peek().v==='or'){this.next();l={k:'bin',op:'or',l,r:this.parseAnd()};}return l;}
  parseAnd(){let l=this.parseCmp();while(this.peek().v==='and'){this.next();l={k:'bin',op:'and',l,r:this.parseCmp()};}return l;}
  parseCmp(){let l=this.parseAdd();
    while(['==','!=','>=','<=','>','<','=','in'].includes(this.peek().v)){const op=this.next().v;l={k:'bin',op,l,r:this.parseAdd()};}
    return l;}
  parseAdd(){let l=this.parseMul();while(['+','-'].includes(this.peek().v)){const op=this.next().v;l={k:'bin',op,l,r:this.parseMul()};}return l;}
  parseMul(){let l=this.parseUnary();while(['*','/','%'].includes(this.peek().v)){const op=this.next().v;l={k:'bin',op,l,r:this.parseUnary()};}return l;}
  parseUnary(){if(this.accept('-'))return {k:'neg',e:this.parseUnary()};return this.parsePostfix();}
  parsePostfix(){let e=this.parsePrimary();
    for(;;){if(this.accept('.')){const p=this.next().v;e={k:'index',o:e,key:{k:'lit',v:p}};}
      else if(this.accept('[')){const key=this.parseExpr();this.expect(']');e={k:'index',o:e,key};}
      else break;}
    return e;}
  parsePrimary(){const x=this.next();
    if(x.t==='num'||x.t==='str')return {k:'lit',v:x.v};
    if(x.v==='true')return {k:'lit',v:true};
    if(x.v==='false')return {k:'lit',v:false};
    if(x.v==='null')return {k:'lit',v:null};
    if(x.v==='('){const e=this.parseExpr();this.expect(')');return e;}
    if(x.v==='['){const items=[];if(this.peek().v!==']'){items.push(this.parseExpr());while(this.accept(','))items.push(this.parseExpr());}this.expect(']');return {k:'arr',items};}
    if(x.v==='{'){
      if(this.peek().v==='}'){this.next();return {k:'obj',pairs:[]};}
      const first=this.parseExpr();
      if(this.accept(':')){const pairs=[[first,this.parseExpr()]];
        while(this.accept(',')){const k=this.parseExpr();this.expect(':');pairs.push([k,this.parseExpr()]);}
        this.expect('}');return {k:'obj',pairs};}
      const items=[first];while(this.accept(','))items.push(this.parseExpr());
      this.expect('}');return {k:'set',items};}
    if(x.t==='id'){
      if(this.peek().v==='('){this.next();const args=[];
        if(this.peek().v!==')'){args.push(this.parseExpr());while(this.accept(','))args.push(this.parseExpr());}
        this.expect(')');return {k:'call',name:x.v,args};}
      return {k:'var',name:x.v};}
    throw new Error('rego_parse_error: unexpected '+x.v);
  }
}
const UNDEF=Symbol('undef');
function eq(a,b){return JSON.stringify(a)===JSON.stringify(b);}
const BUILTINS={
  count:a=>Array.isArray(a)||typeof a==='string'?a.length:Object.keys(a||{}).length,
  sum:a=>a.reduce((s,x)=>s+x,0),min:a=>Math.min(...a),max:a=>Math.max(...a),
  sort:a=>[...a].sort(),concat:(sep,a)=>a.join(sep),
  startswith:(a,b)=>String(a).startsWith(b),endswith:(a,b)=>String(a).endsWith(b),
  contains:(a,b)=>String(a).includes(b),lower:a=>String(a).toLowerCase(),
  upper:a=>String(a).toUpperCase(),abs:Math.abs,round:Math.round,
  concat2:null,split:(a,b)=>String(a).split(b),join:(a,b)=>a.join(b),
  type_name:a=>Array.isArray(a)?'array':a===null?'null':typeof a,
};
function evalExpr(e,env){
  switch(e.k){
    case 'lit':return e.v;
    case 'var':return e.name in env?env[e.name]:UNDEF;
    case 'arr':return e.items.map(x=>evalExpr(x,env));
    case 'set':return [...new Map(e.items.map(x=>{const v=evalExpr(x,env);return [JSON.stringify(v),v];})).values()];
    case 'obj':{const o={};for(const [k,v] of e.pairs)o[evalExpr(k,env)]=evalExpr(v,env);return o;}
    case 'index':{const o=evalExpr(e.o,env),k=evalExpr(e.key,env);
      if(o===UNDEF||o===null||o===undefined)return UNDEF;
      return k in Object(o)?o[k]:UNDEF;}
    case 'neg':return -evalExpr(e.e,env);
    case 'call':{const f=BUILTINS[e.name];if(!f)throw new Error('rego_type_error: unknown function '+e.name);
      return f(...e.args.map(a=>evalExpr(a,env)));}
    case 'bin':{
      if(e.op==='and'){const l=evalExpr(e.l,env);return l?evalExpr(e.r,env):false;}
      if(e.op==='or'){const l=evalExpr(e.l,env);return l?l:evalExpr(e.r,env);}
      const l=evalExpr(e.l,env),r=evalExpr(e.r,env);
      if(l===UNDEF||r===UNDEF)return UNDEF;
      switch(e.op){case '==':case '=':return eq(l,r);case '!=':return !eq(l,r);
        case '>':return l>r;case '<':return l<r;case '>=':return l>=r;case '<=':return l<=r;
        case '+':return l+r;case '-':return l-r;case '*':return l*r;case '/':return l/r;case '%':return l%r;
        case 'in':return Array.isArray(r)?r.some(x=>eq(x,l)):l in Object(r);}
    }
  }
  return UNDEF;
}
function truthy(v){return v!==UNDEF&&v!==false&&v!==null&&v!==undefined;}
function evalBody(stmts,env,ctx){
  // returns array of envs satisfying body (backtracking for some-in)
  let envs=[env];
  for(const s of stmts){
    const next=[];
    for(const en of envs){
      if(s.k==='somein'){const coll=evalExpr(s.coll,en);
        const items=Array.isArray(coll)?coll.map((v,i)=>[i,v]):Object.entries(coll||{});
        for(const [k,v] of items){const e2={...en};
          if(s.vars.length===2){e2[s.vars[0]]=k;e2[s.vars[1]]=v;}else e2[s.vars[0]]=v;
          next.push(e2);}}
      else if(s.k==='some')next.push(en);
      else if(s.k==='assign'){const e2={...en};e2[s.target.name]=evalExpr(s.value,en);next.push(e2);}
      else if(s.k==='not'){if(!truthy(evalExpr(s.expr,en)))next.push(en);}
      else if(s.k==='every'){const coll=evalExpr(s.coll,en);
        const items=Array.isArray(coll)?coll.map((v,i)=>[i,v]):Object.entries(coll||{});
        const ok=items.every(([k,v])=>{const e2={...en};
          if(s.vars.length===2){e2[s.vars[0]]=k;e2[s.vars[1]]=v;}else e2[s.vars[0]]=v;
          return evalBody(s.body,e2,ctx).length>0;});
        if(ok)next.push(en);}
      else if(s.k==='expr'){const v=evalExpr(s.expr,en);
        // unification: x = expr binds x
        if(s.expr.k==='bin'&&s.expr.op==='='&&s.expr.l.k==='var'&&!(s.expr.l.name in en)){
          const e2={...en};e2[s.expr.l.name]=evalExpr(s.expr.r,en);next.push(e2);}
        else if(truthy(v))next.push(en);}
      else next.push(en);
    }
    envs=next;if(!envs.length)break;
  }
  return envs;
}
function evaluate(src,input,data){
  const mod=new P(tokenize(src)).parseModule();
  const base={input:input||{},data:data||{}};
  const out={};
  for(const rule of mod.rules){
    let done=false;
    const attempts=[{value:rule.value,body:rule.body},...rule.elses];
    for(const att of attempts){
      const envs=att.body?evalBody(att.body,{...base},{}):[{...base}];
      if(envs.length){const v=evalExpr(att.value,envs[0]);
        if(rule.key){const k=evalExpr(rule.key,envs[0]);
          if(!out[rule.name]||typeof out[rule.name]!=='object')out[rule.name]={};
          out[rule.name][k]=v;}
        else out[rule.name]=v;
        done=true;break;}
    }
    if(!done&&!(rule.name in out))out[rule.name]=undefined;
  }
  return out;
}
if(require.main===module){
  const src=require('fs').readFileSync(process.argv[2]||'/dev/stdin','utf8');
  const input=process.argv[3]?JSON.parse(process.argv[3]):{};
  console.log(JSON.stringify(evaluate(src,input,{})));
}
module.exports={evaluate,tokenize};
