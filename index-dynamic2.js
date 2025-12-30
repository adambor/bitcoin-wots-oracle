import {Script} from "@scure/btc-signer";
import {toASM} from "./utils.js";
import {WotsRipemd160Dynamic} from "./wots-ripemd160-dynamic.js";
import {writeFileSync} from "fs";

//30b message, 6b window: sha256: 842b
//30b message, 5b window: ripemd160: 798b
const wots = new WotsRipemd160Dynamic(20, 5, 4);

const oracleCount = 7;
const quorum = 4;

const oracles = [];
for(let i = 0; i < oracleCount; i++) {
    const key = wots.genKey();
    oracles.push({
        key,
        publicKey: wots.toPublic(key)
    });
}
console.log(oracles);

const outputScript = Buffer.concat([
    Script.encode([
        quorum
    ]),
    ...oracles.map(oracle => Buffer.concat([
        Script.encode([
            "SWAP",
            "IF"
        ]),
        ...oracle.publicKey.map(value => Script.encode([
                value,
                "TOALTSTACK"
        ])),
        Script.encode([
                "1SUB",
            "ENDIF"
        ])
    ])),
    Script.encode([
        "OP_0",
        "EQUALVERIFY",
    ]),
    ...Array.from({length: quorum}).map((_, index) => Buffer.concat([
        ...Array.from({length: wots.getChecksumKeyLength()}).map((_, checksumIndex) => Script.encode([
            "FROMALTSTACK",
            (wots.getChecksumKeyLength() * 2 + wots.getMessageKeyLength() * 3) * index + checksumIndex * 2 + 1,
            "ROLL"
        ])),
        ...Array.from({length: wots.getMessageKeyLength()}).map((_, msgIndex) => Script.encode([
            "FROMALTSTACK",
            (wots.getChecksumKeyLength() * 2 + wots.getMessageKeyLength() * 3) * index + wots.getChecksumKeyLength() * 2 + 2 + (msgIndex * 3),
            "DUP",
            "ROLL",
            "SWAP",
            "ROLL",
        ])),
    ])),
    ...Array.from({length: quorum}).map(() => Buffer.concat([
        wots.toOutputScriptWithoutKey(true)
    ])),
    Script.encode([
        "FROMALTSTACK",
        "FROMALTSTACK",
        "FROMALTSTACK",
        "FROMALTSTACK",
    ])
]);

const signatureScript = Buffer.concat([
    wots.sign(oracles[1].key, 51),
    wots.sign(oracles[3].key, 52),
    wots.sign(oracles[4].key, 53),
    wots.sign(oracles[6].key, 54),
    Script.encode([
        "OP_1",
        "OP_0",
        "OP_1",
        "OP_1",
        "OP_0",
        "OP_1",
        "OP_0",
    ]),
]);

console.log("# sig script length: "+signatureScript.length);
console.log(toASM(signatureScript));

console.log("# pubkey script length: "+outputScript.length);
console.log(toASM(outputScript));

console.log("# total length: "+(outputScript.length + signatureScript.length));

writeFileSync("script.bitcoin", signatureScript.toString("hex")+outputScript.toString("hex"));
