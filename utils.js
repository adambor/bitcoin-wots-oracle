import {Script} from "@scure/btc-signer";

export function toASM(script) {
    return Script.decode(script).map(val => {
        if(typeof(val) === "number") {
            if(val <= 16) {
                return "OP_"+val;
            }
            return val;
        }
        if(val instanceof Uint8Array) {
            return val.length+" 0x"+Buffer.from(val).toString("hex");
        }
        return "OP_"+val;
    }).join(" ");
}
