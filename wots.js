import {Script} from "@scure/btc-signer";
import {randomBytes} from "crypto";

function scriptHashStage(hashes, pushNum) {
    if(pushNum <= 16) pushNum = "OP_"+pushNum;

    return Script.encode([
        "ROT",
        "IF",
            ...(pushNum==="OP_1" ? [
                "1ADD",
            ] : [
                pushNum,
                "ADD",
            ]),
            "SWAP",
            ...hashes,
            "SWAP",
        "ENDIF",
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

export class Wots {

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

    getKeyLength() {
        return this.getMessageKeyLength() + this.getChecksumKeyLength();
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

    getChecksumBits() {
        return this.windowBits + Math.ceil(Math.log2(this.getMessageKeyLength()));
    }

    getChecksumKeyLength() {
        return Math.ceil(this.getChecksumBits() / this.checksumWindowBits);
    }

    getMessageKeyLength() {
        return Math.ceil(this.messageBits / this.windowBits);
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
     * Expects an array of expected final hashes on the alt stack
     *
     * @return {Buffer<ArrayBuffer>}
     */
    toOutputScriptWithoutKey() {
        const script = [Script.encode([
            "OP_0", //Checksum
            "OP_0", //Value
            "TOALTSTACK",
            "TOALTSTACK",
        ])];

        let leavesBits = this.messageBits;

        //Message signing
        for(let e = 0; e < this.getMessageKeyLength(); e++) {
            const shouldAddDouble = e !== this.getMessageKeyLength() - 1;

            let bits = Math.min(this.windowBits, leavesBits);
            leavesBits -= bits;

            script.push(Script.encode([
                "OP_0", //Value
            ]));

            for(let i = 0; i < bits; i++) {
                script.push(scriptHashStage(this.getHashFnScript(Math.pow(2, i)), Math.pow(2, i)));
            }
            // <preimage> <s'>

            script.push(Script.encode([
                "FROMALTSTACK", //Load total value <s'> <s>
                "OVER", //<s'> <s> <s'>
                "FROMALTSTACK", //Load checksum <s'> <s> <s'> <c>
                "FROMALTSTACK", //Load expected hash <preimage> <s'> <s> <s'> <c> <hash>
                "OP_5",
                "ROLL", //<s'> <s> <s'> <c> <hash> <preimage>
                "EQUALVERIFY", //<s'> <s> <s'> <c>
                "ADD", //<s'> <s> <s' + c>
                "TOALTSTACK", //Save checksum <s'> <s>
                "ADD", //<s' + s>
            ]));

            if(shouldAddDouble) script.push(scriptShiftLeft(bits));

            script.push(Script.encode([
                "TOALTSTACK" //Save total value
            ]));
        }

        script.push(Script.encode([
            "OP_0" // <c'>
        ]));

        //Checksum signing
        let leavesChecksumBits = this.getChecksumBits();
        for(let e = 0; e < this.getChecksumKeyLength(); e++) {
            const last = e === this.getChecksumKeyLength() - 1;

            let bits = Math.min(this.checksumWindowBits, leavesChecksumBits);
            leavesChecksumBits -= bits;

            for (let i = 0; i < bits; i++) {
                script.push(scriptHashStage(
                    this.getHashFnScript(Math.pow(2, i)),
                    Math.pow(2, leavesChecksumBits + i)
                ));
            }
            // <preimage> <c'>

            script.push(Script.encode([
                "FROMALTSTACK", // <preimage> <c'> <s>
                "FROMALTSTACK", // <preimage> <c'> <s> <c>
                "FROMALTSTACK", // <preimage> <c'> <s> <c> <hash>
                "OP_4",
                "ROLL", // <c'> <s> <c> <hash> <preimage>
                "EQUALVERIFY",
                ...(last ? [] : [
                    "TOALTSTACK",
                    "TOALTSTACK"
                ])
            ]));

            // <c'>
            // or when last:
            // <c'> <s> <c>
        }

        // <c'> <s> <c>
        script.push(Script.encode([
            "ROT", // <s> <c> <c'>
            "ADD", // <s> <c + c'>
            this.getMaxChecksum(),
            "EQUALVERIFY",
        ]));

        //<s>

        return Buffer.concat(script);
    }

    toOutputScript(publicKey) {
        const script = [Script.encode([
            "OP_0", //Checksum
            "OP_0", //Value
            "TOALTSTACK",
            "TOALTSTACK",
        ])];

        let leavesBits = this.messageBits;

        //Message signing
        for(let e = 0; e < this.getMessageKeyLength(); e++) {
            const shouldAddDouble = e !== this.getMessageKeyLength() - 1;

            let bits = Math.min(this.windowBits, leavesBits);
            leavesBits -= bits;

            script.push(Script.encode([
                "OP_0", //Value
            ]));

            const hash = publicKey[e];
            for(let i = 0; i < bits; i++) {
                script.push(scriptHashStage(this.getHashFnScript(Math.pow(2, i)), Math.pow(2, i)));
            }
            // <preimage> <s'>

            script.push(Script.encode([
                "FROMALTSTACK", //Load total value <s'> <s>
                "OVER", //<s'> <s> <s'>
                "FROMALTSTACK", //Load checksum <s'> <s> <s'> <c>
                "ADD", //<s'> <s> <s' + c>
                "TOALTSTACK", //Save checksum <s'> <s>
                "ADD", //<s' + s>
            ]));

            if(shouldAddDouble) script.push(scriptShiftLeft(bits));

            script.push(Script.encode([
                "TOALTSTACK" //Save total value
            ]));

            script.push(Script.encode([
                hash,
                "EQUALVERIFY",
            ]));
        }

        script.push(Script.encode([
            "OP_0" // <c'>
        ]));

        //Checksum signing
        const offset = this.getMessageKeyLength();
        let leavesChecksumBits = this.getChecksumBits();
        for(let e = 0; e < this.getChecksumKeyLength(); e++) {
            let bits = Math.min(this.checksumWindowBits, leavesChecksumBits);
            leavesChecksumBits -= bits;

            const hash = publicKey[offset + e];
            for(let i = 0; i < bits; i++) {
                script.push(scriptHashStage(
                    this.getHashFnScript(Math.pow(2, i)),
                    Math.pow(2, leavesChecksumBits + i)
                ));
            }
            // <preimage> <c'>

            script.push(Script.encode([
                "SWAP", // <c'> <preimage>
                hash,
                "EQUALVERIFY"
            ]));

            // <c'>
        }

        script.push(Script.encode([
            "FROMALTSTACK", // <c'> <s>
            "FROMALTSTACK", // <c'> <s> <c>
            "ROT", // <s> <c> <c'>
            "ADD", // <s> <c + c'>
            this.getMaxChecksum(),
            "EQUALVERIFY",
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

            const bitPushes = [];
            for(let i = 0;i<digitBinary.length;i++) {
                bitPushes.push("OP_"+digitBinary.charAt(i));
            }
            let hash = key[e];
            for(let i=0;i<Math.pow(2, bits)-digit-1;i++) {
                hash = this.hashFn(hash);
            }

            scriptSigs.push(Script.encode([
                ...bitPushes,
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
            const bitPushes = [];
            for(let i = 0;i<digitBinary.length;i++) {
                bitPushes.push("OP_"+digitBinary.charAt(i));
            }
            let hash = key[offset + e];
            for(let i=0;i<Math.pow(2, bits)-digit-1;i++) {
                hash = this.hashFn(hash);
            }

            scriptSigs.push(Script.encode([
                ...bitPushes,
                hash
            ]));
        }

        return Buffer.concat(scriptSigs.reverse());
    }

}