import {Wots} from "./wots.js";
import {hash160} from "@scure/btc-signer/utils.js"

export class WotsRipemd160 extends Wots {

    preimageBytes = 20;

    hashFn(data) {
        return hash160(data);
    }

    getHashFnScript(iterations) {
        const hashes = [];
        for(let i=0;i<iterations;i++) {
            hashes.push("HASH160");
        }
        return hashes;
    }

}