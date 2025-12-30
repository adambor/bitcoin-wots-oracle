import {createHash} from "crypto";

const ITERATIONS = 1_000_000;
const TOTAL_SIZE = 4096;
const BLOCK_SIZE = 64;
const FIXED_SIZE = TOTAL_SIZE - BLOCK_SIZE;

// Fixed prefix (63 blocks)
const fixedPrefix = Buffer.alloc(FIXED_SIZE, 0x41);

// Variable last block
const variableBlock = Buffer.alloc(BLOCK_SIZE);

// Utility: mutate last block each iteration
function updateLastBlock(i) {
    variableBlock.writeUInt32BE(i, 0);
}

// --------------------------------------
// Naive full hashing
// --------------------------------------
console.log("Naive full hashing...");

let start = process.hrtime.bigint();

for (let i = 0; i < ITERATIONS; i++) {
    updateLastBlock(i);

    const h = createHash("sha256");
    h.update(fixedPrefix);
    h.update(variableBlock);
    h.digest();
}

let end = process.hrtime.bigint();
let naiveTimeNs = end - start;

console.log(`Time: ${(Number(naiveTimeNs) / 1e6).toFixed(2)} ms`);
console.log(
    `Rate: ${(ITERATIONS / (Number(naiveTimeNs) / 1e9)).toFixed(0)} hashes/sec`
);

// --------------------------------------
// Optimized incremental hashing
// --------------------------------------
console.log("\nOptimized incremental hashing...");

// Pre-hash fixed prefix
const baseHash = createHash("sha256");
baseHash.update(fixedPrefix);

start = process.hrtime.bigint();

for (let i = 0; i < ITERATIONS; i++) {
    updateLastBlock(i);

    const h = baseHash.copy();
    h.update(variableBlock);
    h.digest();
}

end = process.hrtime.bigint();
let optimizedTimeNs = end - start;

console.log(`Time: ${(Number(optimizedTimeNs) / 1e6).toFixed(2)} ms`);
console.log(
    `Rate: ${(ITERATIONS / (Number(optimizedTimeNs) / 1e9)).toFixed(0)} hashes/sec`
);

// --------------------------------------
// Speedup
// --------------------------------------
const speedup = Number(naiveTimeNs) / Number(optimizedTimeNs);
console.log(`\nSpeedup: ${speedup.toFixed(2)}×`);
