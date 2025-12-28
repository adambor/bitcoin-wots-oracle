import {Script} from "@scure/btc-signer";
import {WotsRipemd160} from "./wots-ripemd160.js";

function toASM(script) {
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

//30b message, 6b window: sha256: 842b
//30b message, 5b window: ripemd160: 798b
const sha256Wots = new WotsRipemd160(20, 4, 4);
const oracles = [];
for(let i = 0; i < 3; i++) {
    const key = sha256Wots.genKey();
    oracles.push({
        key,
        publicKey: sha256Wots.toPublic(key)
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
        sha256Wots.toOutputScript(oracle.publicKey), //<value>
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
        "FROMALTSTACK",
        "FROMALTSTACK"
    ])
]);

const attestations = [];

attestations.push(Buffer.concat([
    sha256Wots.sign(oracles[0].key, 39696),
    Script.encode(["OP_1"])
]));
attestations.push(Script.encode(["OP_0"]));
attestations.push(Buffer.concat([
    sha256Wots.sign(oracles[2].key, 39754),
    Script.encode(["OP_1"])
]));
// attestations.push(Buffer.concat([
//     sha256Wots.sign(oracles[3].key, 39721),
//     Script.encode(["OP_1"])
// ]));
// attestations.push(Script.encode(["OP_0"]));
// attestations.push(Script.encode(["OP_0"]));
// attestations.push(Buffer.concat([
//     sha256Wots.sign(oracles[6].key, 39711),
//     Script.encode(["OP_1"])
// ]));
// attestations.push(Buffer.concat([
//     sha256Wots.sign(oracles[7].key, 39711),
//     Script.encode(["OP_1"])
// ]));
// attestations.push(Buffer.concat([
//     sha256Wots.sign(oracles[8].key, 39711),
//     Script.encode(["OP_1"])
// ]));
// attestations.push(Buffer.concat([
//     sha256Wots.sign(oracles[9].key, 39711),
//     Script.encode(["OP_1"])
// ]));
// attestations.push(Buffer.concat([
//     sha256Wots.sign(oracles[10].key, 39711),
//     Script.encode(["OP_1"])
// ]));
// attestations.push(Buffer.concat([
//     sha256Wots.sign(oracles[11].key, 39711),
//     Script.encode(["OP_1"])
// ]));
// attestations.push(Script.encode(["OP_0"]));
// attestations.push(Script.encode(["OP_0"]));
// attestations.push(Script.encode(["OP_0"]));

console.log(Buffer.concat(attestations.reverse()).toString("hex"));
console.log(outputScript.toString("hex"));


//
// const signatureScript = sha256Wots.sign(key, 105);
// console.log("# sig script length: "+signatureScript.length);
// console.log(toASM(signatureScript));
//
// const outputScript = sha256Wots.toOutputScript(publicKey);
// console.log("# pubkey script length: "+outputScript.length);
// console.log(toASM(outputScript));
//
// console.log("# total length: "+(outputScript.length + signatureScript.length));
//
// console.log(signatureScript.toString("hex"));
// console.log(outputScript.toString("hex"));
//
//


