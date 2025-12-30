import {Script} from "@scure/btc-signer";
import {randomBytes} from "crypto";

function scriptHashStageSubtractive(hashes, pushNum) {
    if(pushNum === 1) {
        return Script.encode([
            "DUP",
            "OP_1",
            "GREATERTHANOREQUAL",
            "IF",
                "1SUB",
                "SWAP",
                ...hashes,
                "SWAP",
            "ENDIF"
        ]);
    }
    if(pushNum > 16) {
        return Script.encode([
            pushNum,
            "2DUP",
            "GREATERTHANOREQUAL",
            "IF",
                "SUB",
                "SWAP",
                ...hashes,
                "SWAP",
            "ELSE",
                "DROP",
            "ENDIF"
        ]);
    }

    return Script.encode([
        "DUP",
        pushNum,
        "GREATERTHANOREQUAL",
        "IF",
            pushNum,
            "SUB",
            "SWAP",
            ...hashes,
            "SWAP",
        "ENDIF"
    ]);
}

function scriptShiftLeft(bits) {
    const muls = [];
    for(let i = 0; i < bits; i++) {
        muls.push("DUP");
        muls.push("ADD");
    }
    return Script.encode(muls);
}

export class WotsDynamic {

    messageBits;
    windowBits;
    checksumWindowBits;

    // preimageBytes;
    // hashFn;
    // getHashFnScript;

    constructor(messageBits, windowBits, checksumWindowBits) {
        this.messageBits = messageBits;
        this.windowBits = windowBits;
        this.checksumWindowBits = checksumWindowBits;
    }

    getMessageKeyLength() {
        return Math.ceil(this.messageBits / this.windowBits);
    }

    getChecksumBits() {
        return this.windowBits + Math.ceil(Math.log2(this.getMessageKeyLength()));
    }

    getChecksumKeyLength() {
        return Math.ceil(this.getChecksumBits() / this.checksumWindowBits);
    }

    getMaxChecksum() {
        const fullWords = Math.floor(this.messageBits / this.windowBits);
        const leavesBits = this.messageBits - (fullWords * this.windowBits);
        let maxChecksum = fullWords * Math.pow(2, this.windowBits);
        if(leavesBits>0) {
            maxChecksum += Math.pow(2, leavesBits);
        }
        return maxChecksum;
    }

    genKey() {
        const key = [];
        for(let i = 0; i < this.getMessageKeyLength(); i++) {
            key.push(randomBytes(this.preimageBytes));
        }
        for(let i = 0; i < this.getChecksumKeyLength(); i++) {
            key.push(randomBytes(this.preimageBytes));
        }
        return key;
    }

    toPublic(key) {
        const publicKey = [];

        let leavesBits = this.messageBits;
        for(let i = 0; i < this.getMessageKeyLength(); i++) {
            let bits = Math.min(this.windowBits, leavesBits);
            leavesBits -= bits;
            let hash = key[i];
            for(let e = 0; e < Math.pow(2, bits)-1; e++) {
                hash = this.hashFn(hash);
            }
            publicKey.push(hash);
        }

        let leavesChecksumBits = this.getChecksumBits();
        const offset = this.getMessageKeyLength();
        for(let i = 0; i < this.getChecksumKeyLength(); i++) {
            let bits = Math.min(this.checksumWindowBits, leavesChecksumBits);
            leavesChecksumBits -= bits;
            let hash = key[offset + i];
            for(let e = 0; e < Math.pow(2, bits)-1; e++) {
                hash = this.hashFn(hash);
            }
            publicKey.push(hash);
        }

        return publicKey;
    }

    /**
     * Expects a specific input structure:
     *
     * Values:
     * <w1>
     * <preimage_w1>
     * <hash_w1>
     * ...
     * <w0>
     * <preimage_w0>
     * <hash_w0>
     *
     * //Checksums:
     * <preimage_c1>
     * <hash_c1>
     * ...
     * <preimage_c0>
     * <hash_c0>
     *
     * @return {Buffer<ArrayBuffer>}
     */
    toOutputScriptWithoutKey(keepResultOnAltStack) {
        const script = [];

        let leavesBits = this.messageBits;

        //Message signing
        for(let e = 0; e < this.getMessageKeyLength(); e++) {
            const first = e===0;
            const shouldAddDouble = e !== this.getMessageKeyLength() - 1;

            let bits = Math.min(this.windowBits, leavesBits);
            leavesBits -= bits;

            if(first) {
                script.push(Script.encode([
                    //<s'>
                    "DUP", //Checksum <c>
                    "DUP", //Total value <s>
                ]));
            } else {
                script.push(Script.encode([
                    "DUP", //Partial Value Hint dup: <s'> <s'>
                    "FROMALTSTACK", //Load checksum <s'> <s'> <c>
                    "ADD", //<s'> <s' + c>
                    "OVER", //<s'> <s' + c> <s'>
                    "FROMALTSTACK", //Load total value <s'> <s' + c> <s'> <s>
                    "ADD", //<s'> <s' + c> <s' + s>
                ]));
            }

            if(shouldAddDouble) script.push(scriptShiftLeft(bits));

            script.push(Script.encode([
                "TOALTSTACK", //Save total value <s'> <s' + c>
                "TOALTSTACK" //Save checksum: <s'>
            ]));

            for(let i = bits-1; i>=0; i--) {
                script.push(scriptHashStageSubtractive(this.getHashFnScript(Math.pow(2, i)), Math.pow(2, i)));
            }
            // <hash> 0

            script.push(Script.encode([
                "OP_0",
                "EQUALVERIFY"
            ]));
            // <hash>

            script.push(Script.encode([
                "EQUALVERIFY"
            ]));
        }

        script.push(Script.encode([
            this.getMaxChecksum(),
            "FROMALTSTACK", // <c>
            "SUB", // <max - c>
        ]));

        //Checksum signing
        let leavesChecksumBits = this.getChecksumBits();
        for(let e = 0; e < this.getChecksumKeyLength(); e++) {
            const last = e === this.getChecksumKeyLength() - 1;

            let bits = Math.min(this.checksumWindowBits, leavesChecksumBits);
            leavesChecksumBits -= bits;

            for (let i = bits-1; i >= 0; i--) {
                script.push(scriptHashStageSubtractive(
                    this.getHashFnScript(Math.pow(2, i)),
                    Math.pow(2, leavesChecksumBits + i)
                ));
            }
            // <expectedHash> <hash> 0

            if(last) {
                script.push(Script.encode([
                    "OP_0",
                    "EQUALVERIFY",
                    "EQUALVERIFY"
                ]));
            } else {
                script.push(Script.encode([
                    "TOALTSTACK",
                    "EQUALVERIFY",
                    "FROMALTSTACK"
                ]));
            }
        }

        if(!keepResultOnAltStack) script.push(Script.encode([
            "FROMALTSTACK"
        ]));
        //<s>

        return Buffer.concat(script);
    }

    sign(key, value) {
        if(Math.log2(value)>=this.messageBits) throw new Error("Message too large!");

        let valueBinary = value.toString(2).padStart(this.messageBits, "0");

        let leavesBits = this.messageBits;
        const scriptSigs = [];

        let checksum = 0;

        for(let e = 0; e < this.getMessageKeyLength(); e++) {
            let bits = Math.min(this.windowBits, leavesBits);
            leavesBits -= bits;

            const digitBinary = valueBinary.substring(0, bits);
            valueBinary = valueBinary.substring(bits);

            const digit = parseInt(digitBinary, 2);
            checksum += digit;

            let hash = key[e];
            for(let i=0;i<Math.pow(2, bits)-digit-1;i++) {
                hash = this.hashFn(hash);
            }

            scriptSigs.push(Script.encode([
                digit,
                hash
            ]));
        }

        const offset = this.getMessageKeyLength();
        const signChecksum = this.getMaxChecksum() - checksum;
        let checksumBinary = signChecksum.toString(2).padStart(this.getChecksumBits(), "0");
        let leavesChecksumBits = this.getChecksumBits();

        for(let e = 0; e < this.getChecksumKeyLength(); e++) {
            let bits = Math.min(this.checksumWindowBits, leavesChecksumBits);
            leavesChecksumBits -= bits;

            const digitBinary = checksumBinary.substring(0, bits);
            checksumBinary = checksumBinary.substring(bits);

            const digit = parseInt(digitBinary, 2);
            let hash = key[offset + e];
            for(let i=0;i<Math.pow(2, bits)-digit-1;i++) {
                hash = this.hashFn(hash);
            }

            scriptSigs.push(Script.encode([
                hash
            ]));
        }

        return Buffer.concat(scriptSigs);
    }

}