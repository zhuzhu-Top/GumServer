// @ts-nocheck



import runtime from './java_index.js';

// console.log("runtime.available : ",runtime.androidVersion)
console.log("frida load ok")

runtime.perform(()=>{
    console.log("js ok")
    // console.log("js : ",    runtime.isMainThread())
})