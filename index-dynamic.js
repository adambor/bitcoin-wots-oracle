import {Script} from "@scure/btc-signer";
import {WotsRipemd160} from "./wots-ripemd160.js";
import {toASM} from "./utils.js";

//30b message, 6b window: sha256: 842b
//30b message, 5b window: ripemd160: 798b
const wots = new WotsRipemd160(20, 4, 4);

const oracleCount = 5;
const qorum = 3;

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
        "DUP",
        140,
        160,
        "WITHIN",
        "VERIFY",
        qorum, //<s> <c>
        "SWAP" //<c> <s>
    ]),
    ...oracles.map((oracle, index) => Buffer.concat([
        Script.encode([
            // <val> <count> <sum>
            "ROT", // <count> <sum> <val>
            "IFDUP", // <count> <sum> <val> <val>
            "0NOTEQUAL", // <count> <sum> <val> <val:0/1>
            "IF", // <count> <sum> <val>
                "DUP", // <count> <sum> <val> <val>
                "TOALTSTACK", //Add the value hint on the alt stack: <count> <sum> <val>
        ]),
        ...oracle.publicKey.toReversed().map(val => Script.encode([
                val,
                "TOALTSTACK"
        ])),
        Script.encode([
                "SUB", //<count> <sum - val>
                "SWAP", //<sum - val> <count>
                "1SUB", //<sum - val> <count - 1>
                "SWAP", //<count - 1> <sum - val>
            "ENDIF"
        ]),
    ])),
    Script.encode([
        "OP_0",
        "EQUALVERIFY",
        "OP_0",
        "EQUALVERIFY"
    ]),
    ...Array.from({length: qorum}).map(() => Buffer.concat([
        wots.toOutputScriptWithoutKey(),
        Script.encode([
            "FROMALTSTACK",
            "EQUALVERIFY"
        ])
    ]))
]);

const signatureScript = Buffer.concat([
    wots.sign(oracles[0].key, 53),
    wots.sign(oracles[2].key, 58),
    wots.sign(oracles[4].key, 51),

    Script.encode([
        51
    ]),
    Script.encode([
        "OP_0"
    ]),
    Script.encode([
        58
    ]),
    Script.encode([
        "OP_0"
    ]),
    Script.encode([
        53
    ]),

    Script.encode([
        51 + 58 + 53
    ])
]);

console.log("# sig script length: "+signatureScript.length);
console.log(toASM(signatureScript));

console.log("# pubkey script length: "+outputScript.length);
console.log(toASM(outputScript));

console.log("# total length: "+(outputScript.length + signatureScript.length));

console.log(signatureScript.toString("hex")+outputScript.toString("hex"));
