import {Script} from "@scure/btc-signer";
import {WotsRipemd160} from "./wots-ripemd160.js";
import {toASM} from "./utils.js";
import * as fs from "fs";

//30b message, 6b window: sha256: 842b
//30b message, 5b window: ripemd160: 798b
const wots = new WotsRipemd160(20, 4, 4);
const oracles = [];
for(let i = 0; i < 5; i++) {
    const key = wots.genKey();
    oracles.push({
        key,
        publicKey: wots.toPublic(key)
    });
}
console.log(oracles);

const outputScript = Buffer.concat([
    Script.encode([
        "OP_0",
        "TOALTSTACK"
    ]),
    ...oracles.map(oracle => Buffer.concat([
        Script.encode([
            "IF"
        ]),
        wots.toOutputScript(oracle.publicKey), //<value>
        Script.encode([
                "FROMALTSTACK", //<value> <attestation_count>
                "1ADD", //<value> <attestation_count>
                "SWAP", //<attestation_count> <value>
                "TOALTSTACK", //<value>
                "TOALTSTACK", //<attestation_count>
            "ENDIF"
        ])
    ])),
    Script.encode([
        "FROMALTSTACK",
        "FROMALTSTACK",
        "FROMALTSTACK",
        "FROMALTSTACK"
    ])
]);

const attestations = [];

attestations.push(Buffer.concat([
    wots.sign(oracles[0].key, 142),
    Script.encode(["OP_1"]),
]));
attestations.push(Script.encode(["OP_0"]));
attestations.push(Buffer.concat([
    wots.sign(oracles[2].key, 39754),
    Script.encode(["OP_1"])
]));
attestations.push(Buffer.concat([
    wots.sign(oracles[3].key, 39721),
    Script.encode(["OP_1"])
]));
attestations.push(Script.encode(["OP_0"]));
// attestations.push(Script.encode(["OP_0"]));
// attestations.push(Buffer.concat([
//     wots.sign(oracles[6].key, 39711),
//     Script.encode(["OP_1"])
// ]));
// attestations.push(Buffer.concat([
//     wots.sign(oracles[7].key, 39711),
//     Script.encode(["OP_1"])
// ]));
// attestations.push(Buffer.concat([
//     wots.sign(oracles[8].key, 39711),
//     Script.encode(["OP_1"])
// ]));
// attestations.push(Buffer.concat([
//     wots.sign(oracles[9].key, 39711),
//     Script.encode(["OP_1"])
// ]));
// attestations.push(Buffer.concat([
//     wots.sign(oracles[10].key, 39711),
//     Script.encode(["OP_1"])
// ]));
// attestations.push(Buffer.concat([
//     wots.sign(oracles[11].key, 39711),
//     Script.encode(["OP_1"])
// ]));
// attestations.push(Script.encode(["OP_0"]));
// attestations.push(Script.encode(["OP_0"]));
// attestations.push(Script.encode(["OP_0"]));

const signatureScript = Buffer.concat(attestations.reverse());

console.log(signatureScript.toString("hex"));
console.log(outputScript.toString("hex"));


//
console.log("# sig script length: "+signatureScript.length);
console.log(toASM(signatureScript));

console.log("# pubkey script length: "+outputScript.length);
console.log(toASM(outputScript));

console.log("# total length: "+(outputScript.length + signatureScript.length));

fs.writeFileSync("script.bitcoin", signatureScript.toString("hex") + outputScript.toString("hex"))
//
//


