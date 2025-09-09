// import Java from "frida-java-bridge";
import { log } from "./logger.js";

// const header = Memory.alloc(16);
// header
//     .writeU32(0xdeadbeef).add(4)
//     .writeU32(0xd00ff00d).add(4)
//     .writeU64(uint64("0x1122334455667788"));
// log(hexdump(header.readByteArray(16) as ArrayBuffer, { ansi: true }));

// Process.getModuleByName("libsdk_bc_lib.so")
//     .enumerateExports()
//     .slice(0, 16)
//     .forEach((exp, index) => {
//         log(`export ${index}: ${exp.name}`);
//     });

// Interceptor.attach(Module.getGlobalExportByName("open"), {
//     onEnter(args) {
//         const path = args[0].readUtf8String();
//         log(`open() path="${path}"`);
//     }
// });

// if (Java.available) {
//     Java.perform(() => {
//         send({
//             type: "status",
//             message: "Application class-loader now available"
//         });
//     });
// } else {
//     console.log("No Java VM in this process");
// }

// @ts-ignore
function nopFunction(targetAddress) {
    try {
        // 构造一个空的 NativeCallback，返回 void
        var nop = new NativeCallback(function() {
            console.log("[+] noped func 调用 at " + targetAddress);
            return 0;
        }, 'void', []); // 根据需要修改返回类型和参数列表

        // 使用 Interceptor 替换函数
        Interceptor.replace(targetAddress, nop);
        console.log("[+] Function at " + targetAddress + " has been NOPed.");
    } catch (err) {
        // @ts-ignore
        console.error("[-] Failed to NOP function: " + err.message);
    }
}
function arrayBufferToHexDump(buf:NativePointer, length:number, baseOffset = 0) {
    let view;
    // 1. 如果是 ArrayBuffer / Uint8Array，先拿到 view，并确定 length
    if (buf instanceof ArrayBuffer) {
        view = new Uint8Array(buf);
        length = length || view.length;
    } else if (buf instanceof Uint8Array) {
        view = buf;
        length = length || view.length;
    } else {
        // 2. 兼容 Frida NativePointer/ByteArray —— 这时必须传 length
        if (typeof length !== 'number') {
            throw new Error("arrayBufferToHexDump: missing 'length' argument for NativePointer/ByteArray");
        }
        const raw = buf.readByteArray(length);
        // @ts-ignore
        view = new Uint8Array(raw);
    }

    // 3. baseOffset 默认已经设为 0
    // 4. 分批生成每行 hexdump
    const lines = [];
    for (let i = 0; i < length; i += 16) {
        const slice = view.subarray(i, Math.min(i + 16, length));
        const hexBytes = [];
        const ascii = [];

        for (let j = 0; j < 16; j++) {
            if (j < slice.length) {
                const b = slice[j];
                hexBytes.push(("0" + b.toString(16)).slice(-2));
                ascii.push(b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : ".");
            } else {
                hexBytes.push("  ");
                ascii.push(" ");
            }
            if (j === 7) {
                hexBytes.push(""); // 第 8 字节后留空
            }
        }

        const offsetStr = ("00000000" + (baseOffset + i).toString(16)).slice(-8);
        lines.push(
            `${offsetStr}  ${hexBytes.join(" ")}  ${ascii.join("")}`
        );
    }

    return lines.join("\n");
}

function dump_certificate() {
    Java.perform(function () {
        function uuid(len, radix) {
            var chars = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz'.split('');
            var uuid = [], i;
            radix = radix || chars.length;

            if (len) {
                // Compact form
                for (i = 0; i < len; i++) uuid[i] = chars[0 | Math.random() * radix];
            } else {
                // rfc4122, version 4 form
                var r;

                // rfc4122 requires these characters
                uuid[8] = uuid[13] = uuid[18] = uuid[23] = '-';
                uuid[14] = '4';

                // Fill in random data. At i==19 set the high bits of clock sequence as
                // per rfc4122, sec. 4.1.5
                for (i = 0; i < 36; i++) {
                    if (!uuid[i]) {
                        r = 0 | Math.random() * 16;
                        uuid[i] = chars[(i == 19) ? (r & 0x3) | 0x8 : r];
                    }
                }
            }

            return uuid.join('');
        }

        function storeP12(pri, p7, p12Path, p12Password) {
            var X509Certificate = Java.use("java.security.cert.X509Certificate")
            var p7X509 = Java.cast(p7, X509Certificate);
            var chain = Java.array("java.security.cert.X509Certificate", [p7X509])
            var ks = Java.use("java.security.KeyStore").getInstance("PKCS12", "BC");
            ks.load(null, null);
            ks.setKeyEntry("client", pri, Java.use('java.lang.String').$new(p12Password).toCharArray(), chain);
            try {
                var out = Java.use("java.io.FileOutputStream").$new(p12Path);
                ks.store(out, Java.use('java.lang.String').$new(p12Password).toCharArray())
            } catch (exp) {
                console.log(exp)
            }
        }

        //在服务器校验客户端的情形下，帮助dump客户端证书，并保存为p12的格式，证书密码为r0ysue
        Java.use("java.security.KeyStore$PrivateKeyEntry").getPrivateKey.implementation = function () {
            console.log("getPrivateKey called")
            var result = this.getPrivateKey()
            var packageName = Java.use("android.app.ActivityThread").currentApplication().getApplicationContext().getPackageName();
            storeP12(this.getPrivateKey(), this.getCertificate(), '/sdcard/Download/' + packageName + uuid(10, 16) + '.p12', 'r0ysue');
            return result;
        }

        Java.use("java.security.KeyStore$PrivateKeyEntry").getCertificateChain.implementation = function () {
            console.log("getCertificateChain called")
            var result = this.getCertificateChain()
            var packageName = Java.use("android.app.ActivityThread").currentApplication().getApplicationContext().getPackageName();
            storeP12(this.getPrivateKey(), this.getCertificate(), '/sdcard/Download/' + packageName + uuid(10, 16) + '.p12', 'r0ysue');
            return result;
        }
    });
}

dump_certificate();
Process.attachModuleObserver({
    onAdded(module: Module) {
        console.log("load module : "+ module.name);
        if(module.name == "libclient.so"){
            // Interceptor.attach(module.base.add(0x23157c0),{
            //     onEnter(args){
            //         // console.log("x2 ",this.context.x2)
            //         // console.log("hook 成功")
            //     },
            //     onLeave(ret){
            //         console.log(" ret ",ret)
            //     }
            // })
            Interceptor.attach(module.base.add(0x2352e78),{
                onEnter(args){
                    // console.log("x0  ",args[0])
                    // console.log("hook 成功")
                },
                onLeave(ret){
                    console.log(" ret ",ret)

                }
            })
        }

        // if(module.name == "libsdk_bc_lib.so"){
        //     console.log("加载")
        //     nopFunction(module.base.add(0x14ce10));
        //     Interceptor.attach(module.base.add(0x14fcac),{
        //         onEnter(args){
        //             console.log(arrayBufferToHexDump(args[1],0x200),"\n\n");
        //
        //             // console.log("hook 成功")
        //         }
        //     })
        // }
    }
})
// let clientModule =  Process.findModuleByName("libclient.so");



Java.perform(function(){
    console.log("ok")
// SSLpinning helper —— 定位证书绑定的关键代码
//     Java.use("java.io.File").$init.overload('java.io.File', 'java.lang.String').implementation = function (file, cert) {
//         var result = this.$init(file, cert);
//
//         var stack = Java.use("android.util.Log")
//             .getStackTraceString(Java.use("java.lang.Throwable").$new());
//
//         // 命中条件时打印
//         if (file.getPath().indexOf("cacert") >= 0 && stack.indexOf("X509TrustManagerExtensions.checkServerTrusted") >= 0) {
//             console.log("\n================= SSL Pinning Position Found =================");
//             console.log("Caller Class: " + this.$className + "  Method: <init>(File, String)");
//             console.log("File Path   : " + file.getPath());
//             console.log("Cert Param  : " + cert);
//             console.log("----------------- Stack Trace -----------------");
//             console.log(stack);
//             console.log("==============================================================\n");
//         }
//
//         return result;
//     };

    // var X509TrustManagerExtensions = Java.use("android.net.http.X509TrustManagerExtensions");
    // var ArrayList = Java.use("java.util.ArrayList");
    //
    // X509TrustManagerExtensions.checkServerTrusted.implementation = function (chain, authType, host) {
    //     console.log("\n==== Bypass SSL Pinning ====");
    //     console.log("Host     : " + host);
    //     console.log("AuthType : " + authType);
    //     console.log("ChainLen : " + chain.length);
    //
    //     try {
    //         var cert = chain[0];
    //         console.log("SubjectDN: " + cert.getSubjectDN().toString());
    //         console.log("IssuerDN : " + cert.getIssuerDN().toString());
    //     } catch (e) {
    //         console.log("Parse cert failed: " + e);
    //     }
    //
    //     // 构造一个 Java ArrayList 返回
    //     var fakeList = ArrayList.$new();
    //     for (var i = 0; i < chain.length; i++) {
    //         fakeList.add(chain[i]);
    //     }
    //
    //     return fakeList;
    // };

    // var X509TrustManagerExtensions = Java.use("android.net.http.X509TrustManagerExtensions");
    // var ArrayList = Java.use("java.util.ArrayList");
    // var MessageDigest = Java.use("java.security.MessageDigest");
    //
    // function getFingerprint(cert, algo) {
    //     try {
    //         var md = MessageDigest.getInstance(algo);
    //         var enc = cert.getEncoded();
    //         var digest = md.digest(enc);
    //         var hexs = [];
    //         for (var j = 0; j < digest.length; j++) {
    //             var b = (digest[j] & 0xff).toString(16);
    //             if (b.length === 1) b = "0" + b;
    //             hexs.push(b);
    //         }
    //         return hexs.join(":");
    //     } catch (e) {
    //         return "error:" + e;
    //     }
    // }

    // let AndroidNetworkLibrary = Java.use("org.chromium.net.AndroidNetworkLibrary");
    // AndroidNetworkLibrary["verifyServerCertificates"].implementation = function (bArr, str, str2) {
    //     console.log(`AndroidNetworkLibrary.verifyServerCertificates is called: bArr=${bArr}, str=${str}, str2=${str2}`);
    //     let result = this["verifyServerCertificates"](bArr, str, str2);
    //     console.log(`AndroidNetworkLibrary.verifyServerCertificates result=${result}`);
    //     var AndroidCertVerifyResult = Java.use("org.chromium.net.AndroidCertVerifyResult");
    //     return AndroidCertVerifyResult.$new(0);
    // };

});