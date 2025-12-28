import {Wots} from "./wots.js";
import {createHash} from "crypto";

export class WotsSha256 extends Wots {

    preimageBytes = 32;

    hashFn(data) {
        return createHash("sha256").update(data).digest();
    }

    getHashFnScript(iterations) {
        let hashes = ["SHA256"];
        if(iterations > 1) {
            hashes = [];
            for(let i=0;i<iterations/2;i++) {
                hashes.push("HASH256");
            }
        }
        return hashes;
    }

}