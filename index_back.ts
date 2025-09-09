// @ts-nocheck

import Java from "frida-java-bridge";
import { log } from "./agent/logger.js";

function is_detect(svc_number) {
    if (svc_number === 93) {//__NR_exit 93
        return true
    }
    if (svc_number === 94) {//__NR_exit_group 94
        return true
    }
    if (svc_number === 129) {//__NR_kill 129
        return true
    }
    if (svc_number === 130) {//__NR_tkill 130
        return true
    }
    if (svc_number === 131) {//__NR_tgkill 131
        return true
    }
    return  false
}

function hook_exit() {
    console.log("enter hook exit")
    let targetModule = Process.findModuleByName("libsigner.so")

    for (const section of targetModule.enumerateSections()) {
        if (section.name  == ".text"){
            Memory.scan(ptr(section.address),section.size,"01 00 00 D4",{
                onMatch: function (svc_address, size) {
                    let is_detected_svc = false
                    let currentAddr =  svc_address
                    for (let i = 0; i < 8; i++) {
                        let instructionInfo =  Instruction.parse(ptr(currentAddr))
                        console.log(instructionInfo.address+" 指令 : ", instructionInfo.mnemonic  +" " + instructionInfo.opStr)
                        if(instructionInfo.mnemonic === "mov" && instructionInfo.opStr.startsWith("x8, #")){
                            let svc_num = parseInt(instructionInfo.opStr.replace("x8, #","").trim(),16);
                            console.log("svc_num ", svc_num)

                            if(is_detect(svc_num)){
                                Memory.patchCode(ptr(svc_address), 4, function (code) {
                                    let cw = new Arm64Writer(code, { pc: svc_address });
                                    cw.putBrkImm(1)
                                    cw.flush()
                                })
                            }
                            is_detected_svc =  true
                            break;
                        }
                        currentAddr-=4;
                    }
                    if(!is_detected_svc){  //如果不知道这个svc调用了哪个, 就hook 这个svc
                        Interceptor.attach( svc_address,{
                            onEnter: function (args) {
                                let svc_num = this.context.x8.toUInt32();
                                if(is_detect(svc_num)){
                                    //打印调用栈
                                    console.log("svc_num ", svc_num)
                                    console.log("svc_num ", typeof svc_num)
                                    console.log("调用栈")
                                    console.log(Thread.backtrace(this.context, Backtracer.ACCURATE).map(DebugSymbol.fromAddress).join('\n') + '\n');
                                }

                            },
                        })
                    }

                },
            })
            break
        }
        // console.log(JSON.stringify(section))

    }
    console.log("leave hook exit")

}


Java.perform(()=>{
    console.log("js ok")
})

Process.attachModuleObserver({
    onAdded(module: Module) {
        console.log("load module : "+ module.name);
        if(module.name == "libsigner.so"){
            hook_exit();

            let nSign = module.findExportByName("Java_com_adjust_sdk_sig_NativeLibHelper_nSign")
            console.log("nSign: "+ nSign);
            // Interceptor.attach(nSign,{
            //     onEnter(args){
            //         console.log("hook 成功")
            //     },
            //     onLeave(ret){
            //         console.log(" ret ",ret)
            //     }
            // })
        }
    }
})
