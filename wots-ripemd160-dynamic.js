import {WotsDynamic} from "./wots-dynamic.js";
import {createHash} from "crypto";

export class WotsRipemd160Dynamic extends WotsDynamic {

    preimageBytes = 20;

    hashFn(data) {
        return createHash("ripemd160").update(data).digest();
    }

    getHashFnScript(iterations) {
        const hashes = [];
        for(let i=0;i<iterations;i++) {
            hashes.push("RIPEMD160");
        }
        return hashes;
    }

}