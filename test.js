
const {evaluate}=require('./main.ts');const assert=require('assert');
let r=evaluate('package test\nallow := input.user == "admin"',{user:'admin'});assert.strictEqual(r.allow,true);
r=evaluate('package test\nallow { input.age >= 18; input.country == "PK" }',{age:20,country:'PK'});assert.strictEqual(r.allow,true);
r=evaluate('package test\nallow { some role in input.roles; role == "editor" }',{roles:['viewer','editor']});assert.strictEqual(r.allow,true);
r=evaluate('package test\ntotal := sum(input.nums)\nn := count(input.nums)',{nums:[1,2,3]});assert.strictEqual(r.total,6);assert.strictEqual(r.n,3);
r=evaluate('package test\nallow { every x in input.xs { x > 0 } }',{xs:[1,2]});assert.strictEqual(r.allow,true);
r=evaluate('package test\nallow { not input.banned }',{});assert.strictEqual(r.allow,true);
r=evaluate('package test\nmsg := "hi" { input.x > 5 } else := "lo" { true }',{x:1});assert.strictEqual(r.msg,'lo');
console.log('rego tests: 7 passed');
